/* Arremon WAF module — inline L7 request/response inspection and rewriting.
 *
 * Works in reverse-proxy deployments (including TLS-terminating MITM mode:
 * Arremon terminates client TLS and connects to the real upstream over
 * HTTPS) because core hooks expose both request and upstream response bodies
 * to this module before bytes are sent to the client.
 *
 * Modes:
 *   mode block   active mode: rules with action=block deny (default 403) and
 *                log/audit; rules with action=alert still only alert.
 *   mode detect  passive/sensor mode: every match logs/audits but nothing is
 *                blocked (rules keep their configured action in the log).
 *
 * Rule directive:
 *   rule <id> <severity> <block|alert> <body|regex|response_body|response_regex> <pattern> [message]
 *
 * Legacy directives (block_body, block_regex, block_response_body,
 * replace_response, headers, allow_path, max_scan) remain supported. The
 * default deny response body is "Blocked by Arremon WAF\n", or configurable
 * with deny_status/deny_body/deny_content_type/deny_header.
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <regex.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/modcfg.h"

#define W_PAT 160
#define W_RX 64
#define W_REP 16
#define W_HDR 16
#define W_ALLOW 16
#define W_ID 40
#define W_SEV 16
#define W_MSG 160

typedef struct {
    char pat[256];
    char id[W_ID];
    char severity[W_SEV];
    char msg[W_MSG];
    int block;
} WPattern;

typedef struct {
    regex_t re;
    int ok;
    char pattern[512];
    char id[W_ID];
    char severity[W_SEV];
    char msg[W_MSG];
    int block;
} WRx;

typedef struct { char from[192], to[192]; } WRep;
typedef struct { char name[64], val[256]; } WHdr;

struct mf_site_cfg {
    int mode_block;          /* 1 active/block, 0 passive/detect */
    int preset;
    int max_scan;
    int deny_status;
    char deny_body[512];
    char deny_content_type[128];
    WHdr deny_headers[8];
    int ndeny_headers;
    char allow_path[W_ALLOW][192];
    int nallow;
    WPattern req_pat[W_PAT];
    int nreq;
    WPattern resp_pat[W_PAT];
    int nresp;
    WRx rx[W_RX];
    int nrx;
    WRx resp_rx[W_RX];
    int nresp_rx;
    char rx_src[W_RX][512];
    int nrx_src;
    char resp_rx_src[W_RX][512];
    int nresp_rx_src;
    WRep rep[W_REP];
    int nrep;
    WHdr req_add[W_HDR], resp_add[W_HDR];
    int nreq_add, nresp_add;
    char req_remove[W_HDR][64];
    int nreq_remove;
};

typedef struct {
    const mf_host_api *host;
    int m_requests, m_alerts, m_blocked;
} WafCtx;

static const char *basic_patterns[] = {
    "union select", "select * from", "' or '1'='1", "\" or \"1\"=\"1",
    "<script", "javascript:", "onerror=", "document.cookie", "eval(",
    "../", "..\\", "/etc/passwd", "/etc/shadow", "php://", "base64_decode(",
    "waitfor delay", "benchmark(", "information_schema", "sleep(",
    "; cat ", "; wget ", "; curl ", "cmd.exe", "powershell",
    "sqlmap", "nikto", "acunetix", "nmap scripting engine", NULL
};

static void copy_rule_meta(WPattern *p, const char *id, const char *sev,
                           const char *msg, int block) {
    snprintf(p->id, sizeof(p->id), "%s", id ? id : "legacy");
    snprintf(p->severity, sizeof(p->severity), "%s", sev ? sev : "medium");
    snprintf(p->msg, sizeof(p->msg), "%s", msg ? msg : "");
    p->block = block;
}

static int add_req_pat(struct mf_site_cfg *c, const char *p, const char *id,
                       const char *sev, const char *msg, int block) {
    WPattern *w;
    if (c->nreq >= W_PAT) return -1;
    w = &c->req_pat[c->nreq++];
    snprintf(w->pat, sizeof(w->pat), "%s", p);
    copy_rule_meta(w, id, sev, msg, block);
    return 0;
}

static int add_resp_pat(struct mf_site_cfg *c, const char *p, const char *id,
                        const char *sev, const char *msg, int block) {
    WPattern *w;
    if (c->nresp >= W_PAT) return -1;
    w = &c->resp_pat[c->nresp++];
    snprintf(w->pat, sizeof(w->pat), "%s", p);
    copy_rule_meta(w, id, sev, msg, block);
    return 0;
}

static int add_req_rx(struct mf_site_cfg *c, const char *pat, const char *id,
                      const char *sev, const char *msg, int block) {
    if (c->nrx_src >= W_RX) return -1;
    snprintf(c->rx_src[c->nrx_src], sizeof(c->rx_src[0]), "%s", pat);
    snprintf(c->rx[c->nrx].id, sizeof(c->rx[0].id), "%s", id ? id : "legacy-rx");
    snprintf(c->rx[c->nrx].severity, sizeof(c->rx[0].severity), "%s", sev ? sev : "high");
    snprintf(c->rx[c->nrx].msg, sizeof(c->rx[0].msg), "%s", msg ? msg : "regex rule");
    snprintf(c->rx[c->nrx].pattern, sizeof(c->rx[0].pattern), "%s", pat);
    c->rx[c->nrx].block = block;
    c->rx_src[c->nrx_src][sizeof(c->rx_src[0]) - 1] = 0;
    c->nrx_src++;
    c->nrx++;
    return 0;
}

static int add_resp_rx(struct mf_site_cfg *c, const char *pat, const char *id,
                       const char *sev, const char *msg, int block) {
    if (c->nresp_rx_src >= W_RX) return -1;
    snprintf(c->resp_rx_src[c->nresp_rx_src], sizeof(c->resp_rx_src[0]), "%s", pat);
    snprintf(c->resp_rx[c->nresp_rx].id, sizeof(c->resp_rx[0].id), "%s", id ? id : "legacy-rx");
    snprintf(c->resp_rx[c->nresp_rx].severity, sizeof(c->resp_rx[0].severity), "%s", sev ? sev : "high");
    snprintf(c->resp_rx[c->nresp_rx].msg, sizeof(c->resp_rx[0].msg), "%s", msg ? msg : "response regex rule");
    snprintf(c->resp_rx[c->nresp_rx].pattern, sizeof(c->resp_rx[0].pattern), "%s", pat);
    c->resp_rx[c->nresp_rx].block = block;
    c->nresp_rx_src++;
    c->nresp_rx++;
    return 0;
}

static int parse_bool_action(const char *s, int *block_out) {
    if (!strcmp(s, "block") || !strcmp(s, "deny") || !strcmp(s, "prevent")) {
        *block_out = 1;
        return 0;
    }
    if (!strcmp(s, "alert") || !strcmp(s, "detect") || !strcmp(s, "log") ||
        !strcmp(s, "passive")) {
        *block_out = 0;
        return 0;
    }
    return -1;
}

static void parse_block(const char *text, size_t len, struct mf_site_cfg *c,
                        mf_error *err, int is_global) {
    ModCfg it;
    char line[1024];
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[10];
        int n = modcfg_split(line, a, 10);
        if (n < 1) continue;
        if (!strcmp(a[0], "mode") && n >= 2) {
            if (!strcmp(a[1], "detect") || !strcmp(a[1], "detection") ||
                !strcmp(a[1], "passive"))
                c->mode_block = 0;
            else if (!strcmp(a[1], "block") || !strcmp(a[1], "active") ||
                     !strcmp(a[1], "prevent"))
                c->mode_block = 1;
            else if (is_global && err && !err->message[0])
                snprintf(err->message, sizeof(err->message), "waf: mode expects block|detect");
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
        if (!strcmp(a[0], "deny_status") && n >= 2) {
            int v = atoi(a[1]);
            if (v < 400 || v > 599) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message), "waf: deny_status must be 400..599");
            } else c->deny_status = v;
            continue;
        }
        if (!strcmp(a[0], "deny_body") && n >= 2) {
            snprintf(c->deny_body, sizeof(c->deny_body), "%s", a[1]);
            continue;
        }
        if (!strcmp(a[0], "deny_content_type") && n >= 2) {
            snprintf(c->deny_content_type, sizeof(c->deny_content_type), "%s", a[1]);
            continue;
        }
        if (!strcmp(a[0], "deny_header") && n >= 3) {
            if (c->ndeny_headers < 8) {
                WHdr *h = &c->deny_headers[c->ndeny_headers++];
                snprintf(h->name, sizeof(h->name), "%s", a[1]);
                snprintf(h->val, sizeof(h->val), "%s", a[2]);
            }
            continue;
        }
        /* Structured commercial-style rule line. */
        if (!strcmp(a[0], "rule") && n >= 6) {
            const char *id = a[1], *sev = a[2], *act = a[3], *match = a[4], *pat = a[5];
            const char *msg = n >= 7 ? a[6] : "";
            int block = 1;
            if (parse_bool_action(act, &block)) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "waf: rule %s has invalid action '%s'", id, act);
                continue;
            }
            if (!strcmp(match, "body") || !strcmp(match, "request") ||
                !strcmp(match, "request_body")) {
                add_req_pat(c, pat, id, sev, msg, block);
            } else if (!strcmp(match, "regex") || !strcmp(match, "request_regex")) {
                add_req_rx(c, pat, id, sev, msg, block);
            } else if (!strcmp(match, "response_body") || !strcmp(match, "response")) {
                add_resp_pat(c, pat, id, sev, msg, block);
            } else if (!strcmp(match, "response_regex")) {
                add_resp_rx(c, pat, id, sev, msg, block);
            } else if (err && !err->message[0]) {
                snprintf(err->message, sizeof(err->message),
                         "waf: rule %s has unknown match type '%s'", id, match);
            }
            continue;
        }
        if ((!strcmp(a[0], "block_body") || !strcmp(a[0], "block_request") ||
             !strcmp(a[0], "block_path")) && n >= 2) {
            add_req_pat(c, a[1], "legacy-body", "medium", a[1], 1);
            continue;
        }
        if ((!strcmp(a[0], "alert_body") || !strcmp(a[0], "alert_path")) && n >= 2) {
            add_req_pat(c, a[1], "legacy-alert-body", "low", a[1], 0);
            continue;
        }
        if (!strcmp(a[0], "block_regex") && n >= 2) {
            add_req_rx(c, a[1], "legacy-regex", "high", a[1], 1);
            continue;
        }
        if (!strcmp(a[0], "alert_regex") && n >= 2) {
            add_req_rx(c, a[1], "legacy-alert-regex", "low", a[1], 0);
            continue;
        }
        if (!strcmp(a[0], "block_response_body") && n >= 2) {
            add_resp_pat(c, a[1], "legacy-response", "high", a[1], 1);
            continue;
        }
        if (!strcmp(a[0], "alert_response_body") && n >= 2) {
            add_resp_pat(c, a[1], "legacy-alert-response", "low", a[1], 0);
            continue;
        }
        if (!strcmp(a[0], "block_response_regex") && n >= 2) {
            add_resp_rx(c, a[1], "legacy-response-regex", "high", a[1], 1);
            continue;
        }
        if (!strcmp(a[0], "alert_response_regex") && n >= 2) {
            add_resp_rx(c, a[1], "legacy-alert-response-regex", "low", a[1], 0);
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
    c->deny_status = 403;
    snprintf(c->deny_body, sizeof(c->deny_body), "Blocked by Arremon WAF\n");
    snprintf(c->deny_content_type, sizeof(c->deny_content_type),
             "text/plain; charset=utf-8");
    if (g && gl) parse_block(g, gl, c, &tmp, 1);
    if (s && sl) parse_block(s, sl, c, &tmp, 0);
    if (tmp.message[0]) {
        if (err) *err = tmp;
        free(c);
        return MF_STATUS_ERR;
    }
    if (c->preset) {
        for (i = 0; basic_patterns[i]; i++) {
            char id[W_ID];
            snprintf(id, sizeof(id), "preset-%03d", i + 1);
            add_req_pat(c, basic_patterns[i], id,
                        i < 8 ? "critical" : "high", basic_patterns[i], 1);
        }
    }
    for (i = 0; i < c->nrx; i++) {
        if (regcomp(&c->rx[i].re, c->rx_src[i],
                    REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) {
            c->rx[i].ok = 1;
        } else if (err) {
            snprintf(err->message, sizeof(err->message),
                     "waf: invalid regex '%s'", c->rx_src[i]);
            while (--i >= 0) if (c->rx[i].ok) regfree(&c->rx[i].re);
            for (i = 0; i < c->nresp_rx; i++) if (c->resp_rx[i].ok) regfree(&c->resp_rx[i].re);
            free(c);
            return MF_STATUS_ERR;
        }
    }
    for (i = 0; i < c->nresp_rx; i++) {
        if (regcomp(&c->resp_rx[i].re, c->resp_rx_src[i],
                    REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) {
            c->resp_rx[i].ok = 1;
        } else if (err) {
            int j;
            snprintf(err->message, sizeof(err->message),
                     "waf: invalid response regex '%s'", c->resp_rx_src[i]);
            for (j = 0; j < c->nrx; j++) if (c->rx[j].ok) regfree(&c->rx[j].re);
            for (j = 0; j < i; j++) if (c->resp_rx[j].ok) regfree(&c->resp_rx[j].re);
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
    for (i = 0; i < c->nrx; i++) if (c->rx[i].ok) regfree(&c->rx[i].re);
    for (i = 0; i < c->nresp_rx; i++) if (c->resp_rx[i].ok) regfree(&c->resp_rx[i].re);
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

static void sanitize_copy(char *dst, size_t cap, const char *src) {
    size_t i = 0;
    if (!cap) return;
    if (!src) { dst[0] = 0; return; }
    while (src[i] && i + 1 < cap) {
        unsigned char ch = (unsigned char)src[i];
        dst[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        i++;
    }
    dst[i] = 0;
}

static int rule_is_blocking(const struct mf_site_cfg *c, int rule_block) {
    return c->mode_block && rule_block;
}

static void emit_alert(WafCtx *ctx, const struct mf_site_cfg *c,
                       mf_request *req, const char *id, const char *sev,
                       const char *msg, const char *phase, int blocking) {
    char path[160], logmsg[768], detail[768];
    const char *raw = ctx->host->req_path(req);
    sanitize_copy(path, sizeof(path), raw ? raw : "");
    snprintf(logmsg, sizeof(logmsg),
             "waf %s id=%s severity=%s phase=%s mode=%s path=%.120s msg=%.180s",
             blocking ? "BLOCK" : "ALERT", id, sev, phase,
             c->mode_block ? "active" : "passive", path, msg ? msg : "");
    ctx->host->log(MF_LOGLEVEL_WARN, logmsg);
    snprintf(detail, sizeof(detail),
             "id=%s severity=%s phase=%s rule_action=%s enforcement=%s path=%.120s msg=%.180s",
             id, sev, phase, blocking ? "block" : "alert",
             blocking ? "blocked" : "detected", path, msg ? msg : "");
    if (ctx->host->audit_event)
        ctx->host->audit_event((mf_module *)ctx, req, blocking ? "waf_block" : "waf_alert", detail);
    if (ctx->m_alerts >= 0 && ctx->host->metric_add)
        ctx->host->metric_add(ctx->m_alerts, 1.0);
    if (blocking && ctx->m_blocked >= 0 && ctx->host->metric_add)
        ctx->host->metric_add(ctx->m_blocked, 1.0);
}

typedef struct {
    int blocked;
    char id[W_ID];
    char severity[W_SEV];
    char msg[W_MSG];
} ScanResult;

static void scan_request(WafCtx *ctx, const struct mf_site_cfg *c,
                         mf_request *req, ScanResult *res) {
    size_t tlen = 0, blen = 0;
    const char *target = ctx->host->req_target(req);
    const char *path = ctx->host->req_path(req);
    const unsigned char *body = ctx->host->req_body(req, &blen);
    int i;
    char *buf = NULL;
    size_t cap = 0, used = 0;
    static const char *hdrs[] = { "User-Agent", "Referer", "Cookie",
                                  "Content-Type", "X-Forwarded-For", NULL };
    if (is_allow(c, path)) return;
    tlen = strlen(target);
    {
        size_t bcap = blen > (size_t)c->max_scan ? (size_t)c->max_scan : blen;
        cap = tlen * 3 + 3 + 2048 + bcap * 2 + 3;
    }
    buf = malloc(cap);
    if (!buf) return;
    memcpy(buf, target, tlen); used = tlen; buf[used++] = '\n';
    used += url_decode(target, buf + used, cap - used - 1);
    buf[used++] = '\n';
    for (i = 0; hdrs[i]; i++) {
        size_t vl = 0, avail, n;
        const char *v = ctx->host->req_header_get(req, hdrs[i], &vl);
        if (!v || !vl || used + 2 >= cap) continue;
        avail = cap - used - 2;
        n = vl < avail ? vl : avail;
        if (n > 1024) n = 1024;
        memcpy(buf + used, v, n); used += n; buf[used++] = '\n';
    }
    if (body && blen && used + 3 < cap) {
        size_t n = blen > (size_t)c->max_scan ? (size_t)c->max_scan : blen;
        if (n > (cap - used - 3) / 2) n = (cap - used - 3) / 2;
        memcpy(buf + used, body, n); used += n; buf[used++] = '\n';
        /* Also scan the URL-decoded body (form/percent-encoded payloads). */
        if (used + 1 < cap) {
            char *tmp = malloc(n + 1);
            if (tmp) {
                size_t dn;
                memcpy(tmp, body, n); tmp[n] = 0;
                dn = url_decode(tmp, buf + used, cap - used - 1);
                used += dn;
                free(tmp);
            }
            buf[used++] = '\n';
        }
    }
    buf[used] = 0;
    for (i = 0; i < c->nreq; i++) {
        if (contains_ci((unsigned char *)buf, used, c->req_pat[i].pat)) {
            int blocking = rule_is_blocking(c, c->req_pat[i].block);
            emit_alert(ctx, c, req, c->req_pat[i].id, c->req_pat[i].severity,
                       c->req_pat[i].msg, "request", blocking);
            if (blocking && !res->blocked) {
                res->blocked = 1;
                snprintf(res->id, sizeof(res->id), "%s", c->req_pat[i].id);
                snprintf(res->severity, sizeof(res->severity), "%s", c->req_pat[i].severity);
                snprintf(res->msg, sizeof(res->msg), "%s", c->req_pat[i].msg);
            }
        }
    }
    for (i = 0; i < c->nrx; i++) {
        if (c->rx[i].ok && regexec(&c->rx[i].re, buf, 0, NULL, 0) == 0) {
            int blocking = rule_is_blocking(c, c->rx[i].block);
            emit_alert(ctx, c, req, c->rx[i].id, c->rx[i].severity,
                       c->rx[i].msg, "request", blocking);
            if (blocking && !res->blocked) {
                res->blocked = 1;
                snprintf(res->id, sizeof(res->id), "%s", c->rx[i].id);
                snprintf(res->severity, sizeof(res->severity), "%s", c->rx[i].severity);
                snprintf(res->msg, sizeof(res->msg), "%s", c->rx[i].msg);
            }
        }
    }
    free(buf);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    WafCtx *ctx = (WafCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    ScanResult res;
    int i;
    if (!c) return MF_FLOW_CONTINUE;
    memset(&res, 0, sizeof(res));
    scan_request(ctx, c, req, &res);
    if (res.blocked) {
        char hdr[128];
        ctx->host->req_respond(req, c->deny_status, c->deny_content_type,
                               c->deny_body, strlen(c->deny_body));
        ctx->host->req_response_header(req, "X-WAF-Rule", res.id);
        ctx->host->req_response_header(req, "X-WAF-Severity", res.severity);
        ctx->host->req_response_header(req, "X-WAF-Action", "blocked");
        ctx->host->req_response_header(req, "X-WAF-Mode", "active");
        for (i = 0; i < c->ndeny_headers; i++)
            ctx->host->req_response_header(req, c->deny_headers[i].name,
                                           c->deny_headers[i].val);
        snprintf(hdr, sizeof(hdr), "rule=%s severity=%s", res.id, res.severity);
        if (ctx->host->audit_event)
            ctx->host->audit_event((mf_module *)ctx, req, "waf_blocked_response", hdr);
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
    int i, modified = 0, blocked = 0;
    char block_id[W_ID] = "", block_sev[W_SEV] = "", block_msg[W_MSG] = "";
    if (!c) return MF_FLOW_CONTINUE;
    for (i = 0; i < c->nresp_add; i++) {
        ctx->host->resp_header_add(resp, c->resp_add[i].name,
                                   c->resp_add[i].val);
        modified = 1;
    }
    body = ctx->host->resp_body(resp, &blen);
    for (i = 0; i < c->nresp; i++) {
        if (body && contains_ci(body, blen, c->resp_pat[i].pat)) {
            int blocking = rule_is_blocking(c, c->resp_pat[i].block);
            emit_alert(ctx, c, req, c->resp_pat[i].id, c->resp_pat[i].severity,
                       c->resp_pat[i].msg, "response", blocking);
            if (blocking && !blocked) {
                blocked = 1;
                snprintf(block_id, sizeof(block_id), "%s", c->resp_pat[i].id);
                snprintf(block_sev, sizeof(block_sev), "%s", c->resp_pat[i].severity);
                snprintf(block_msg, sizeof(block_msg), "%s", c->resp_pat[i].msg);
            }
        }
    }
    if (body && blen) {
        char *copy = malloc(blen + 1);
        if (copy) {
            memcpy(copy, body, blen);
            copy[blen] = 0;
            for (i = 0; i < c->nresp_rx; i++) {
                if (c->resp_rx[i].ok && regexec(&c->resp_rx[i].re, copy, 0, NULL, 0) == 0) {
                    int blocking = rule_is_blocking(c, c->resp_rx[i].block);
                    emit_alert(ctx, c, req, c->resp_rx[i].id, c->resp_rx[i].severity,
                               c->resp_rx[i].msg, "response", blocking);
                    if (blocking && !blocked) {
                        blocked = 1;
                        snprintf(block_id, sizeof(block_id), "%s", c->resp_rx[i].id);
                        snprintf(block_sev, sizeof(block_sev), "%s", c->resp_rx[i].severity);
                        snprintf(block_msg, sizeof(block_msg), "%s", c->resp_rx[i].msg);
                    }
                }
            }
            free(copy);
        }
    }
    if (blocked) {
        ctx->host->resp_set_status(resp, c->deny_status);
        ctx->host->resp_body_set(resp, c->deny_body, strlen(c->deny_body));
        ctx->host->resp_header_set(resp, "Content-Type", c->deny_content_type);
        ctx->host->resp_header_remove(resp, "Content-Encoding");
        ctx->host->resp_header_remove(resp, "ETag");
        ctx->host->resp_header_remove(resp, "Content-MD5");
        ctx->host->resp_header_set(resp, "X-WAF-Rule", block_id);
        ctx->host->resp_header_set(resp, "X-WAF-Severity", block_sev);
        ctx->host->resp_header_set(resp, "X-WAF-Action", "blocked");
        ctx->host->resp_header_set(resp, "X-WAF-Mode", "active");
        for (i = 0; i < c->ndeny_headers; i++)
            ctx->host->resp_header_set(resp, c->deny_headers[i].name,
                                       c->deny_headers[i].val);
        return MF_FLOW_MODIFIED;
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
    int i, deny = 0;
    if (!c || !chunk || !chunk->data || !chunk->len) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++) {
        size_t al = strlen(c->allow_path[i]);
        if (al && !strncmp(path, c->allow_path[i], al)) return MF_FLOW_CONTINUE;
    }
    for (i = 0; i < c->nreq; i++) {
        if (contains_ci(chunk->data, chunk->len, c->req_pat[i].pat)) {
            int blocking = rule_is_blocking(c, c->req_pat[i].block);
            emit_alert(ctx, c, req, c->req_pat[i].id, c->req_pat[i].severity,
                       c->req_pat[i].msg, "request_body", blocking);
            if (blocking) deny = 1;
        }
    }
    for (i = 0; i < c->nrx; i++) {
        if (c->rx[i].ok) {
            char *copy = malloc(chunk->len + 1);
            if (copy) {
                memcpy(copy, chunk->data, chunk->len);
                copy[chunk->len] = 0;
                if (regexec(&c->rx[i].re, copy, 0, NULL, 0) == 0) {
                    int blocking = rule_is_blocking(c, c->rx[i].block);
                    emit_alert(ctx, c, req, c->rx[i].id, c->rx[i].severity,
                               c->rx[i].msg, "request_body", blocking);
                    if (blocking) deny = 1;
                }
                free(copy);
            }
        }
    }
    return deny ? MF_FLOW_DENY : MF_FLOW_CONTINUE;
}

/* STREAM phase: inspect/rewrite SSE/streamed HTTP body chunks and WebSocket
 * text frames in place (same-length replacements; block aborts the stream). */
static mf_flow on_stream(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                         mf_stream_chunk *chunk) {
    WafCtx *ctx = (WafCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i, modified = 0, deny = 0;
    if (!c || !chunk || !chunk->data || !chunk->len) return MF_FLOW_CONTINUE;
    if ((chunk->flags & MF_STREAM_FLAG_FRAME) &&
        chunk->opcode != 0 && chunk->opcode != 1)
        return MF_FLOW_CONTINUE; /* only text/continuation frames */
    for (i = 0; i < c->nresp; i++) {
        if (contains_ci(chunk->data, chunk->len, c->resp_pat[i].pat)) {
            int blocking = rule_is_blocking(c, c->resp_pat[i].block);
            emit_alert(ctx, c, req, c->resp_pat[i].id, c->resp_pat[i].severity,
                       c->resp_pat[i].msg, "stream_response", blocking);
            if (blocking) deny = 1;
        }
    }
    if (deny) return MF_FLOW_DENY;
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
    WafCtx *ctx = (WafCtx *)m;
    (void)cfg; (void)req; (void)status; (void)bytes; (void)latency_us;
    if (ctx && ctx->m_requests >= 0 && ctx->host->metric_add)
        ctx->host->metric_add(ctx->m_requests, 1.0);
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    WafCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    ctx->m_requests = ctx->m_alerts = ctx->m_blocked = -1;
    if (host->metric_register) {
        ctx->m_requests = host->metric_register(
            "waf_requests_total", MF_METRIC_COUNTER, "module=waf,kind=request",
            "Requests inspected by the Arremon WAF");
        ctx->m_alerts = host->metric_register(
            "waf_alerts_total", MF_METRIC_COUNTER, "module=waf,kind=alert",
            "WAF rule matches detected (passive + active)");
        ctx->m_blocked = host->metric_register(
            "waf_blocked_total", MF_METRIC_COUNTER, "module=waf,kind=blocked",
            "Requests blocked by WAF rules in active mode");
    }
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
    .id = "org.arremon.waf", .name = "waf", .version = "1.1.0",
    .description = "Inline L7 WAF (ID/severity rules, passive/active modes, SOC audit alerts, MITM proxy)",
    .license = "Apache-2.0", .flags = 0, .init = mod_init,
    .shutdown = mod_shutdown, .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
