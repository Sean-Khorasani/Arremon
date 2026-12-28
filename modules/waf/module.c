/* Minnow WAF module — inline L7 request/response inspection and rewriting.
 *
 * Works in reverse-proxy deployments (including TLS-terminating MITM mode:
 * Minnow terminates client TLS and connects to the real upstream over
 * HTTPS) because core hooks expose both request and upstream response bodies
 * to this module before bytes are sent to the client.
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <regex.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/modcfg.h"

#define W_PAT 96
#define W_REP 16
#define W_HDR 16
#define W_ALLOW 16

typedef struct { char pat[256]; } WPat;
typedef struct { char from[192], to[192]; } WRep;
typedef struct { char name[64], val[256]; } WHdr;

struct mf_site_cfg {
    int mode_block;          /* 1 block, 0 detect */
    int preset;              /* built-in signatures active */
    int max_scan;
    char allow_path[W_ALLOW][192];
    int nallow;
    WPat req_pat[W_PAT];
    int nreq;
    WPat resp_pat[W_PAT];
    int nresp;
    WRep rep[W_REP];
    int nrep;
    WHdr req_add[W_HDR], resp_add[W_HDR];
    int nreq_add, nresp_add;
    char req_remove[W_HDR][64];
    int nreq_remove;
    regex_t rx[16];
    int nrx;
    int rx_ok[16];
    char extra_regex[128][192];
    int nextra_rx;
};

typedef struct { const mf_host_api *host; } WafCtx;

static const char *basic_patterns[] = {
    "union select", "select * from", "' or '1'='1", "\" or \"1\"=\"1",
    "<script", "javascript:", "onerror=", "document.cookie", "eval(",
    "../", "..\\", "/etc/passwd", "/etc/shadow", "php://", "base64_decode(",
    "waitfor delay", "benchmark(", "information_schema", "sleep(",
    "; cat ", "; wget ", "; curl ", "cmd.exe", "powershell",
    "sqlmap", "nikto", "acunetix", "nmap scripting engine", NULL
};

static int contains_ci(const unsigned char *hay, size_t hlen,
                       const char *needle) {
    size_t nlen = strlen(needle), i, j;
    if (!nlen || hlen < nlen) return 0;
    for (i = 0; i + nlen <= hlen; i++) {
        for (j = 0; j < nlen; j++) {
            unsigned char a = hay[i + j], b = (unsigned char)needle[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
            if (a != b) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static int add_req_pat(struct mf_site_cfg *c, const char *p) {
    if (c->nreq >= W_PAT) return -1;
    snprintf(c->req_pat[c->nreq++].pat, 256, "%s", p);
    return 0;
}
static int add_resp_pat(struct mf_site_cfg *c, const char *p) {
    if (c->nresp >= W_PAT) return -1;
    snprintf(c->resp_pat[c->nresp++].pat, 256, "%s", p);
    return 0;
}

static void parse_block(const char *text, size_t len, struct mf_site_cfg *c,
                        mf_error *err, int is_global) {
    ModCfg it;
    char line[1024];
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[8];
        int n = modcfg_split(line, a, 8);
        if (n < 1) continue;
        if (!strcmp(a[0], "mode") && n >= 2) {
            if (!strcmp(a[1], "detect") || !strcmp(a[1], "detection")) c->mode_block = 0;
            else c->mode_block = 1;
            continue;
        }
        if (!strcmp(a[0], "preset") && n >= 2) {
            c->preset = strcmp(a[1], "off") != 0;
            continue;
        }
        if (!strcmp(a[0], "allow_path") && n >= 2) {
            if (c->nallow < W_ALLOW)
                snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
            continue;
        }
        if ((!strcmp(a[0], "block_body") || !strcmp(a[0], "block_request") ||
             !strcmp(a[0], "block_path")) && n >= 2) {
            add_req_pat(c, a[1]);
            continue;
        }
        if (!strcmp(a[0], "block_regex") && n >= 2) {
            if (c->nextra_rx < 16) {
                snprintf(c->extra_regex[c->nextra_rx], 192, "%s", a[1]);
                c->nextra_rx++;
            }
            continue;
        }
        if (!strcmp(a[0], "block_response_body") && n >= 2) {
            add_resp_pat(c, a[1]);
            continue;
        }
        if (!strcmp(a[0], "replace_response") && n >= 3) {
            if (c->nrep < W_REP) {
                snprintf(c->rep[c->nrep].from, sizeof(c->rep[0].from), "%s", a[1]);
                snprintf(c->rep[c->nrep].to, sizeof(c->rep[0].to), "%s", a[2]);
                c->nrep++;
            }
            continue;
        }
        if (!strcmp(a[0], "add_request_header") && n >= 3) {
            WHdr *h;
            if (c->nreq_add >= W_HDR) continue;
            h = &c->req_add[c->nreq_add++];
            snprintf(h->name, sizeof(h->name), "%s", a[1]);
            snprintf(h->val, sizeof(h->val), "%s", a[2]);
            continue;
        }
        if (!strcmp(a[0], "add_response_header") && n >= 3) {
            WHdr *h;
            if (c->nresp_add >= W_HDR) continue;
            h = &c->resp_add[c->nresp_add++];
            snprintf(h->name, sizeof(h->name), "%s", a[1]);
            snprintf(h->val, sizeof(h->val), "%s", a[2]);
            continue;
        }
        if (!strcmp(a[0], "remove_request_header") && n >= 2) {
            if (c->nreq_remove < W_HDR)
                snprintf(c->req_remove[c->nreq_remove++], 64, "%s", a[1]);
            continue;
        }
        if (!strcmp(a[0], "max_scan") && n >= 2) {
            c->max_scan = atoi(a[1]);
            continue;
        }
        if (is_global && err && err->message[0] == 0)
            snprintf(err->message, sizeof(err->message), "waf: unknown directive '%s'", a[0]);
        /* Site-level unknown directives are reported by caller if needed; keep
         * permissive for forward compatibility (ignore comments). */
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c;
    mf_error tmp;
    int i;
    (void)m; (void)site;
    memset(&tmp, 0, sizeof(tmp));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    c->mode_block = 1;
    c->preset = 1;
    c->max_scan = 1024 * 1024;
    if (g && gl) parse_block(g, gl, c, &tmp, 1);
    if (s && sl) parse_block(s, sl, c, &tmp, 0);
    if (tmp.message[0]) {
        if (err) *err = tmp;
        free(c);
        return MF_STATUS_ERR;
    }
    if (c->preset) {
        for (i = 0; basic_patterns[i]; i++) add_req_pat(c, basic_patterns[i]);
    }
    for (i = 0; i < c->nextra_rx; i++) {
        if (regcomp(&c->rx[c->nrx], c->extra_regex[i],
                    REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) {
            c->nrx++;
        } else if (err) {
            snprintf(err->message, sizeof(err->message),
                     "waf: invalid regex '%s'", c->extra_regex[i]);
            free(c);
            return MF_STATUS_ERR;
        }
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfgp) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i;
    (void)m;
    if (!c) return;
    for (i = 0; i < c->nrx; i++) regfree(&c->rx[i]);
    free(c);
}

static int is_allow(const struct mf_site_cfg *c, const char *path) {
    int i;
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return 1;
    return 0;
}

static size_t url_decode(const char *src, char *dst, size_t cap) {
    size_t o = 0;
    while (*src && o + 1 < cap) {
        if (src[0] == '%' && src[1] && src[2]) {
            int hi = src[1], lo = src[2];
            int hv = (hi >= '0' && hi <= '9') ? hi - '0' : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10 : -1;
            int lv = (lo >= '0' && lo <= '9') ? lo - '0' : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10 : -1;
            if (hv >= 0 && lv >= 0) {
                dst[o++] = (char)((hv << 4) | lv);
                src += 3;
                continue;
            }
        }
        if (*src == '+') { dst[o++] = ' '; src++; continue; }
        dst[o++] = *src++;
    }
    dst[o] = 0;
    return o;
}

static int scan_request(const struct mf_site_cfg *c, mf_request *req,
                        const mf_host_api *h) {
    size_t tlen = 0, blen = 0;
    const char *target = h->req_target(req);
    const char *path = h->req_path(req);
    const unsigned char *body = h->req_body(req, &blen);
    int i;
    char *buf = NULL;
    size_t cap = 0, used = 0;
    static const char *hdrs[] = { "User-Agent", "Referer", "Cookie",
                                  "Content-Type", "X-Forwarded-For", NULL };
    if (is_allow(c, path)) return 0;
    tlen = strlen(target);
    cap = tlen * 3 + 2 + 1024 + (blen > (size_t)c->max_scan ? (size_t)c->max_scan : blen);
    buf = malloc(cap);
    if (!buf) return 0;
    memcpy(buf, target, tlen); used = tlen; buf[used++] = '\n';
    used += url_decode(target, buf + used, cap - used - 1);
    buf[used++] = '\n';
    for (i = 0; hdrs[i]; i++) {
        size_t vl = 0;
        const char *v = h->req_header_get(req, hdrs[i], &vl);
        if (v && vl) {
            size_t n = vl < 1024 - used ? vl : (used < 1024 ? 1024 - used : 0);
            if (n) { memcpy(buf + used, v, n); used += n; buf[used++] = '\n'; }
        }
    }
    if (body && blen) {
        size_t n = blen > (size_t)c->max_scan ? (size_t)c->max_scan : blen;
        memcpy(buf + used, body, n); used += n;
    }
    for (i = 0; i < c->nreq; i++) {
        if (contains_ci((unsigned char *)buf, used, c->req_pat[i].pat)) {
            char msg[320];
            snprintf(msg, sizeof(msg), "waf %s rule body[%d]=%s path=%.120s",
                     c->mode_block ? "BLOCK" : "ALERT", i, c->req_pat[i].pat, path);
            h->log(MF_LOGLEVEL_WARN, msg);
            free(buf);
            return 1;
        }
    }
    for (i = 0; i < c->nrx; i++) {
        if (regexec(&c->rx[i], buf, 0, NULL, 0) == 0) {
            char msg[256];
            snprintf(msg, sizeof(msg), "waf %s rule regex[%d]=%s path=%.120s",
                     c->mode_block ? "BLOCK" : "ALERT", i, c->extra_regex[i], path);
            h->log(MF_LOGLEVEL_WARN, msg);
            free(buf);
            return 1;
        }
    }
    free(buf);
    return 0;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    WafCtx *ctx = (WafCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i;
    if (!c) return MF_FLOW_CONTINUE;
    if (scan_request(c, req, ctx->host) && c->mode_block) {
        ctx->host->req_respond(req, 403, "text/plain; charset=utf-8",
                               "Blocked by Minnow WAF\n", sizeof("Blocked by Minnow WAF\n") - 1);
        return MF_FLOW_DENY;
    }
    for (i = 0; i < c->nreq_add; i++)
        ctx->host->req_header_set(req, c->req_add[i].name, c->req_add[i].val);
    for (i = 0; i < c->nreq_remove; i++)
        ctx->host->req_header_remove(req, c->req_remove[i]);
    return (c->nreq_add || c->nreq_remove) ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static mf_flow on_response(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                           mf_response *resp) {
    WafCtx *ctx = (WafCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    size_t blen = 0;
    const unsigned char *body;
    int i, modified = 0;
    (void)req;
    if (!c) return MF_FLOW_CONTINUE;
    for (i = 0; i < c->nresp_add; i++) {
        ctx->host->resp_header_add(resp, c->resp_add[i].name,
                                   c->resp_add[i].val);
        modified = 1;
    }
    body = ctx->host->resp_body(resp, &blen);
    for (i = 0; i < c->nresp; i++) {
        if (body && contains_ci(body, blen, c->resp_pat[i].pat)) {
            char msg[320];
            snprintf(msg, sizeof(msg), "waf %s response rule[%d]=%s",
                     c->mode_block ? "BLOCK" : "ALERT", i, c->resp_pat[i].pat);
            ctx->host->log(MF_LOGLEVEL_WARN, msg);
            if (c->mode_block) {
                ctx->host->resp_set_status(resp, 403);
                ctx->host->resp_body_set(resp, "Blocked by Minnow WAF\n", sizeof("Blocked by Minnow WAF\n") - 1);
                ctx->host->resp_header_set(resp, "Content-Type", "text/plain; charset=utf-8");
                ctx->host->resp_header_remove(resp, "Content-Encoding");
                return MF_FLOW_MODIFIED;
            }
        }
    }
    if (body && c->nrep) {
        unsigned char *nb = NULL;
        size_t nlen = 0;
        for (i = 0; i < c->nrep; i++) {
            const unsigned char *cur = nb ? nb : body;
            size_t clen = nb ? nlen : blen;
            size_t fl = strlen(c->rep[i].from), tl = strlen(c->rep[i].to);
            const unsigned char *pos = fl ? memmem(cur, clen, c->rep[i].from, fl) : NULL;
            while (pos) {
                size_t off = (size_t)(pos - cur);
                size_t newlen = clen - fl + tl;
                unsigned char *tmp = malloc(newlen + 1);
                if (!tmp) break;
                memcpy(tmp, cur, off);
                memcpy(tmp + off, c->rep[i].to, tl);
                memcpy(tmp + off + tl, cur + off + fl, clen - off - fl);
                free(nb);
                nb = tmp; nlen = newlen; cur = nb; clen = nlen;
                pos = memmem(cur + off + tl, clen - off - tl, c->rep[i].from, fl);
                modified = 1;
            }
        }
        if (nb) {
            ctx->host->resp_body_set(resp, nb, nlen);
            free(nb);
        }
    }
    if (modified) {
        ctx->host->resp_header_remove(resp, "ETag");
        ctx->host->resp_header_remove(resp, "Content-MD5");
    }
    return modified ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

/* REQUEST_BODY phase: chunk-by-chunk request-body inspection for HTTP/2 and
 * HTTP/3 DATA frames (no buffering requirement). */
static mf_flow on_request_body(mf_module *m, mf_site_cfg *cfgp,
                               mf_request *req, mf_stream_chunk *chunk) {
    WafCtx *ctx = (WafCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path;
    int i;
    if (!c || !chunk || !chunk->data || !chunk->len) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++) {
        size_t al = strlen(c->allow_path[i]);
        if (al && !strncmp(path, c->allow_path[i], al)) return MF_FLOW_CONTINUE;
    }
    for (i = 0; i < c->nreq; i++) {
        if (contains_ci(chunk->data, chunk->len, c->req_pat[i].pat)) {
            char msg[320];
            snprintf(msg, sizeof(msg), "waf %s request-body rule[%d]=%s",
                     c->mode_block ? "BLOCK" : "ALERT", i, c->req_pat[i].pat);
            ctx->host->log(MF_LOGLEVEL_WARN, msg);
            if (c->mode_block) return MF_FLOW_DENY;
        }
    }
    return MF_FLOW_CONTINUE;
}

/* STREAM phase: inspect/rewrite SSE/streamed HTTP body chunks and WebSocket
 * text frames in place (same-length replacements; block aborts the stream). */
static mf_flow on_stream(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                         mf_stream_chunk *chunk) {
    WafCtx *ctx = (WafCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i, modified = 0;
    (void)req;
    if (!c || !chunk || !chunk->data || !chunk->len) return MF_FLOW_CONTINUE;
    if ((chunk->flags & MF_STREAM_FLAG_FRAME) &&
        chunk->opcode != 0 && chunk->opcode != 1)
        return MF_FLOW_CONTINUE; /* only text/continuation frames */
    for (i = 0; i < c->nresp; i++) {
        if (contains_ci(chunk->data, chunk->len, c->resp_pat[i].pat)) {
            char msg[320];
            snprintf(msg, sizeof(msg), "waf %s stream response rule[%d]=%s",
                     c->mode_block ? "BLOCK" : "ALERT", i, c->resp_pat[i].pat);
            ctx->host->log(MF_LOGLEVEL_WARN, msg);
            if (c->mode_block) return MF_FLOW_DENY;
        }
    }
    for (i = 0; i < c->nrep; i++) {
        size_t fl = strlen(c->rep[i].from), tl = strlen(c->rep[i].to);
        size_t off = 0;
        if (!fl || fl != tl) continue;
        while (off + fl <= chunk->len) {
            if (!memcmp(chunk->data + off, c->rep[i].from, fl)) {
                memcpy(chunk->data + off, c->rep[i].to, tl);
                off += fl;
                modified = 1;
            } else {
                off++;
            }
        }
    }
    return modified ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static void on_log(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us) {
    (void)m; (void)cfg; (void)req; (void)status; (void)bytes; (void)latency_us;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    WafCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "waf";
    ops.phases = MF_FILTER_PHASE_REQUEST | MF_FILTER_PHASE_RESPONSE |
                 MF_FILTER_PHASE_LOG | MF_FILTER_PHASE_STREAM |
                 MF_FILTER_PHASE_REQUEST_BODY;
    ops.priority = 20;
    ops.flags = MF_FILTER_FLAG_BODY | MF_FILTER_FLAG_RESP_MODIFY;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    ops.on_response = on_response;
    ops.on_log = on_log;
    ops.on_stream = on_stream;
    ops.on_request_body = on_request_body;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.waf", .name = "waf", .version = "1.0.0",
    .description = "Inline L7 WAF (request/response inspection, rewrite, MITM reverse proxy)",
    .license = "Apache-2.0", .flags = 0, .init = mod_init,
    .shutdown = mod_shutdown, .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
