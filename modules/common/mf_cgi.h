/* Shared header-only helpers for CGI-style upstream protocol modules
 * (SCGI/uWSGI/AJP): dynamic byte buffer, request-header iterator and
 * CGI-headers-to-HTTP/1.1 response conversion. Uses only libc + public
 * module headers. */
#ifndef ARREMON_MF_CGI_H
#define ARREMON_MF_CGI_H
#include <ctype.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MF_CGI_MAX_RESPONSE (32u * 1024u * 1024u)

typedef struct {
    unsigned char *p;
    size_t len;
    size_t cap;
} MfCgiBuf;

static inline void mf_cgi_buf_free(MfCgiBuf *b) {
    free(b->p);
    b->p = NULL;
    b->len = 0;
    b->cap = 0;
}

static inline int mf_cgi_buf_reserve(MfCgiBuf *b, size_t extra) {
    size_t need, cap;
    unsigned char *np;
    if (extra > SIZE_MAX - b->len) return -1;
    need = b->len + extra;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 128;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    np = realloc(b->p, cap);
    if (!np) return -1;
    b->p = np;
    b->cap = cap;
    return 0;
}

static inline int mf_cgi_buf_append(MfCgiBuf *b, const void *data, size_t len) {
    if (mf_cgi_buf_reserve(b, len)) return -1;
    if (len) memcpy(b->p + b->len, data, len);
    b->len += len;
    return 0;
}

static inline int mf_cgi_buf_puts(MfCgiBuf *b, const char *s) {
    return mf_cgi_buf_append(b, s, strlen(s));
}

static inline int mf_cgi_buf_printf(MfCgiBuf *b, const char *fmt, ...) {
    char tmp[128];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;
    return mf_cgi_buf_append(b, tmp, (size_t)n);
}

static inline int mf_cgi_ci_eq(const char *p, size_t n, const char *lit) {
    size_t ln = strlen(lit), i;
    if (n != ln) return 0;
    for (i = 0; i < n; i++)
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)lit[i]))
            return 0;
    return 1;
}

static inline int mf_cgi_is_hop(const char *name, size_t n) {
    return mf_cgi_ci_eq(name, n, "connection") ||
           mf_cgi_ci_eq(name, n, "keep-alive") ||
           mf_cgi_ci_eq(name, n, "transfer-encoding") ||
           mf_cgi_ci_eq(name, n, "upgrade") ||
           mf_cgi_ci_eq(name, n, "proxy-connection") ||
           mf_cgi_ci_eq(name, n, "te") ||
           mf_cgi_ci_eq(name, n, "trailer");
}

typedef void (*MfCgiHeaderCb)(void *arg, const char *name, size_t name_len,
                              const char *value, size_t value_len);

/* Iterate headers of a raw HTTP/1 request head (request line + headers).
 * Stops at the blank line or end of buffer. */
static inline void mf_cgi_for_each_request_header(const char *raw, size_t len,
                                                  MfCgiHeaderCb cb, void *arg) {
    size_t pos = 0, i = 0;
    if (!raw || !len) return;
    while (i < len && raw[i] != '\n') i++;
    if (i < len) i++;
    pos = i;
    while (pos < len) {
        size_t start = pos, end;
        const char *colon;
        while (pos < len && raw[pos] != '\n') pos++;
        end = pos;
        if (end > start && raw[end - 1] == '\r') end--;
        if (pos < len) pos++;
        if (end == start) break; /* blank line ends headers */
        colon = memchr(raw + start, ':', end - start);
        if (!colon) continue;
        {
            const char *name = raw + start;
            size_t nlen = (size_t)(colon - name);
            const char *val = colon + 1;
            size_t vlen = (size_t)((raw + end) - val);
            while (nlen && (name[nlen - 1] == ' ' || name[nlen - 1] == '\t'))
                nlen--;
            while (vlen && (*val == ' ' || *val == '\t')) {
                val++;
                vlen--;
            }
            while (vlen && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t'))
                vlen--;
            if (nlen) cb(arg, name, nlen, val, vlen);
        }
    }
}

static inline void mf_cgi_trim(const char **p, size_t *n);

static inline int mf_cgi_request_header_get(const char *raw, size_t len,
                                            const char *want,
                                            const char **val, size_t *vlen) {
    size_t pos = 0, wlen = strlen(want);
    if (!raw || !len) return 0;
    while (pos < len && raw[pos] != '\n') pos++;
    if (pos < len) pos++;
    while (pos < len) {
        size_t start = pos, end;
        const char *colon, *name;
        size_t nlen;
        while (pos < len && raw[pos] != '\n') pos++;
        end = pos;
        if (end > start && raw[end - 1] == '\r') end--;
        if (pos < len) pos++;
        if (end == start) break;
        colon = memchr(raw + start, ':', end - start);
        if (!colon) continue;
        name = raw + start;
        nlen = (size_t)(colon - name);
        mf_cgi_trim(&name, &nlen);
        if (nlen == wlen && !strncasecmp(name, want, wlen)) {
            const char *v = colon + 1;
            size_t vl = (size_t)((raw + end) - v);
            mf_cgi_trim(&v, &vl);
            if (val) *val = v;
            if (vlen) *vlen = vl;
            return 1;
        }
    }
    return 0;
}

static inline int mf_cgi_line(const unsigned char *raw, size_t len,
                              size_t *pos, const char **line, size_t *llen) {
    size_t start = *pos, end;
    if (start >= len) return 0;
    while (*pos < len && raw[*pos] != '\n') (*pos)++;
    end = *pos;
    if (end > start && raw[end - 1] == '\r') end--;
    if (*pos < len) (*pos)++;
    *line = (const char *)(raw + start);
    *llen = end - start;
    return 1;
}

static inline void mf_cgi_trim(const char **p, size_t *n) {
    const char *s = *p;
    size_t len = *n;
    while (len && (*s == ' ' || *s == '\t')) {
        s++;
        len--;
    }
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t')) len--;
    *p = s;
    *n = len;
}

/* Convert a CGI-style response (Status/headers CRLFCRLF body) into a complete
 * HTTP/1.1 response with accurate Content-Length/Connection. Returns 0 and
 * sets *out (caller frees with free), or -1 on malformed/oversized input. */
static inline int mf_cgi_build_http_response(const unsigned char *raw,
                                             size_t raw_len, int keep_alive,
                                             int is_head,
                                             unsigned char **out,
                                             size_t *out_len) {
    size_t hdr_len = 0, body_off = 0, pos = 0, i;
    const unsigned char *body;
    size_t body_len;
    char status[200] = "200 OK";
    int have_upstream_cl = 0;
    int found_sep = 0;
    uint64_t upstream_cl = 0;
    MfCgiBuf hdrs = {0}, resp = {0};
    const char *line;
    size_t llen;
    int first = 1;
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!raw || !out || !out_len) return -1;
    for (i = 0; i + 3 < raw_len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' &&
            raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_len = i;
            body_off = i + 4;
            found_sep = 1;
            break;
        }
    }
    if (!found_sep) {
        for (i = 0; i + 1 < raw_len; i++) {
            if (raw[i] == '\n' && raw[i + 1] == '\n') {
                hdr_len = i;
                body_off = i + 2;
                found_sep = 1;
                break;
            }
        }
    }
    if (!found_sep || body_off > raw_len) return -1;
    body = raw + body_off;
    body_len = raw_len - body_off;
    if (body_len > MF_CGI_MAX_RESPONSE) return -1;
    while (mf_cgi_line(raw, hdr_len, &pos, &line, &llen)) {
        const char *colon;
        const char *name, *val;
        size_t nlen, vlen;
        if (llen == 0) continue;
        if (first) {
            first = 0;
            if (llen >= 7 && mf_cgi_ci_eq(line, 7, "status:")) {
                val = line + 7;
                vlen = llen - 7;
                mf_cgi_trim(&val, &vlen);
                if (vlen && vlen < sizeof(status)) {
                    size_t k;
                    for (k = 0; k < vlen; k++)
                        status[k] = (val[k] >= 0x20 && val[k] != 0x7f)
                                        ? val[k] : ' ';
                    status[vlen] = 0;
                }
                continue;
            }
            if (llen >= 5 && !strncasecmp(line, "HTTP/", 5)) {
                const char *sp = memchr(line, ' ', llen);
                if (sp) {
                    val = sp + 1;
                    vlen = (size_t)((line + llen) - val);
                    mf_cgi_trim(&val, &vlen);
                    if (vlen && vlen < sizeof(status)) {
                        size_t k;
                        for (k = 0; k < vlen; k++)
                            status[k] = (val[k] >= 0x20 && val[k] != 0x7f)
                                            ? val[k] : ' ';
                        status[vlen] = 0;
                    }
                }
                continue;
            }
        }
        colon = memchr(line, ':', llen);
        if (!colon) continue;
        name = line;
        nlen = (size_t)(colon - line);
        val = colon + 1;
        vlen = llen - nlen - 1;
        mf_cgi_trim(&name, &nlen);
        mf_cgi_trim(&val, &vlen);
        if (!nlen) continue;
        if (mf_cgi_ci_eq(name, nlen, "content-length")) {
            size_t k;
            uint64_t v = 0;
            int digits = 0;
            for (k = 0; k < vlen; k++) {
                if (val[k] < '0' || val[k] > '9') break;
                digits = 1;
                if (v > (UINT64_MAX - (unsigned)(val[k] - '0')) / 10) {
                    digits = 0;
                    break;
                }
                v = v * 10 + (unsigned)(val[k] - '0');
            }
            if (digits) {
                upstream_cl = v;
                have_upstream_cl = 1;
            }
            continue;
        }
        if (mf_cgi_ci_eq(name, nlen, "status") ||
            mf_cgi_is_hop(name, nlen))
            continue;
        if (mf_cgi_buf_append(&hdrs, name, nlen) ||
            mf_cgi_buf_puts(&hdrs, ": ") ||
            mf_cgi_buf_append(&hdrs, val, vlen) ||
            mf_cgi_buf_puts(&hdrs, "\r\n"))
            goto fail;
    }
    if (mf_cgi_buf_puts(&resp, "HTTP/1.1 ") ||
        mf_cgi_buf_puts(&resp, status) ||
        mf_cgi_buf_puts(&resp, "\r\n"))
        goto fail;
    if (hdrs.len && mf_cgi_buf_append(&resp, hdrs.p, hdrs.len)) goto fail;
    {
        uint64_t cl = is_head
                          ? (have_upstream_cl ? upstream_cl : 0)
                          : (uint64_t)body_len;
        if (mf_cgi_buf_printf(&resp, "Content-Length: %llu\r\n",
                              (unsigned long long)cl) ||
            mf_cgi_buf_puts(&resp, keep_alive ? "Connection: keep-alive\r\n"
                                              : "Connection: close\r\n") ||
            mf_cgi_buf_puts(&resp, "\r\n"))
            goto fail;
    }
    if (!is_head && body_len && mf_cgi_buf_append(&resp, body, body_len))
        goto fail;
    mf_cgi_buf_free(&hdrs);
    *out = resp.p;
    *out_len = resp.len;
    return 0;
fail:
    mf_cgi_buf_free(&hdrs);
    mf_cgi_buf_free(&resp);
    return -1;
}

#endif
