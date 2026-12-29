/* Static CIDR / geo-label access policy module (P6 ecosystem).
 *
 * Config (global or site module block):
 *   geo_file <path>            lines: <cidr> <label>   (IPv4/IPv6 CIDRs)
 *   cidr <cidr> <label>        inline rule (repeatable)
 *   deny_label <label>         return 403 for matching label (repeatable)
 *   deny_default 0|1           deny clients with no matching CIDR
 *   default_label <label>      label used when no CIDR matches
 *   header_name <name>         request header set to the matched label
 *                              (default X-Geo-Label)
 *
 * Longest-prefix match wins. No external database/library is required; the
 * policy file is parsed at config compile time (bounded to 1 MiB / 4096 rules)
 * and hot reload picks up changes atomically with the module generation. */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "../common/modcfg.h"

#define GEO_MAX_RULES 4096u
#define GEO_MAX_DENY 16u
#define GEO_MAX_LABEL 64u
#define GEO_MAX_FILE (1024u * 1024u)

typedef struct {
    int family; /* AF_INET or AF_INET6 */
    unsigned char addr[16];
    int prefix;
    char label[GEO_MAX_LABEL];
} GeoRule;

struct mf_site_cfg {
    GeoRule *rules;
    size_t nrules;
    size_t cap;
    char deny[GEO_MAX_DENY][GEO_MAX_LABEL];
    unsigned ndeny;
    char header[64];
    char default_label[GEO_MAX_LABEL];
    int deny_default;
};

typedef struct {
    const mf_host_api *host;
} Ctx;

static char *trim(char *s) {
    size_t n, i;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    (void)i;
    return s;
}

static int parse_cidr(const char *text, GeoRule *r, mf_error *err) {
    char buf[128], *slash, *end;
    int prefix;
    memset(r, 0, sizeof(*r));
    if (!text || strlen(text) >= sizeof(buf)) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: invalid CIDR");
        return -1;
    }
    snprintf(buf, sizeof(buf), "%s", text);
    slash = strchr(buf, '/');
    if (!slash) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: CIDR requires /prefix: %s", text);
        return -1;
    }
    *slash++ = 0;
    if (!*buf || !*slash) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: invalid CIDR: %s", text);
        return -1;
    }
    if (inet_pton(AF_INET, buf, r->addr) == 1) {
        r->family = AF_INET;
        prefix = (int)strtol(slash, &end, 10);
        if (*end || prefix < 0 || prefix > 32) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "geoip: invalid IPv4 prefix in %s", text);
            return -1;
        }
    } else if (inet_pton(AF_INET6, buf, r->addr) == 1) {
        r->family = AF_INET6;
        prefix = (int)strtol(slash, &end, 10);
        if (*end || prefix < 0 || prefix > 128) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "geoip: invalid IPv6 prefix in %s", text);
            return -1;
        }
    } else {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: invalid address in %s", text);
        return -1;
    }
    r->prefix = prefix;
    return 0;
}

static int check_label(const char *label, mf_error *err) {
    size_t i, n = strlen(label);
    if (n == 0 || n >= GEO_MAX_LABEL) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: label must be 1..%u bytes", GEO_MAX_LABEL - 1);
        return -1;
    }
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)label[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "geoip: invalid label '%s'", label);
            return -1;
        }
    }
    return 0;
}

static int add_rule(struct mf_site_cfg *c, const char *cidr, const char *label,
                    mf_error *err) {
    GeoRule r;
    if (c->nrules >= GEO_MAX_RULES) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: too many CIDR rules (max %u)", GEO_MAX_RULES);
        return -1;
    }
    if (parse_cidr(cidr, &r, err) || check_label(label, err)) return -1;
    snprintf(r.label, sizeof(r.label), "%s", label);
    if (c->nrules == c->cap) {
        size_t nc = c->cap ? c->cap * 2 : 16;
        GeoRule *nr;
        if (nc > GEO_MAX_RULES) nc = GEO_MAX_RULES;
        nr = realloc(c->rules, nc * sizeof(*nr));
        if (!nr) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "geoip: out of memory");
            return -1;
        }
        c->rules = nr;
        c->cap = nc;
    }
    c->rules[c->nrules++] = r;
    return 0;
}

static int parse_rule_text(char *line, struct mf_site_cfg *c, const char *where,
                           int lineno, mf_error *err) {
    char *hash = strchr(line, '#');
    char *a, *b, *rest;
    if (hash) *hash = 0;
    line = trim(line);
    if (!*line) return 0;
    a = line;
    b = a;
    while (*b && *b != ' ' && *b != '\t') b++;
    if (!*b) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: %s:%d: expected '<cidr> <label>'",
                          where, lineno);
        return -1;
    }
    *b++ = 0;
    while (*b == ' ' || *b == '\t') b++;
    rest = b;
    while (*rest && *rest != ' ' && *rest != '\t') rest++;
    *rest = 0;
    if (!*b) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: %s:%d: missing label", where, lineno);
        return -1;
    }
    if (add_rule(c, a, b, err)) {
        if (err && err->message[0]) {
            char saved[256];
            snprintf(saved, sizeof(saved), "%s", err->message);
            snprintf(err->message, sizeof(err->message),
                     "geoip: %s:%d: %.210s", where, lineno, saved);
        }
        return -1;
    }
    return 0;
}

static int load_file(const char *path, struct mf_site_cfg *c, mf_error *err) {
    struct stat st;
    FILE *f;
    char line[1024];
    int lineno = 0;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: cannot open geo_file '%s'", path);
        return -1;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > GEO_MAX_FILE) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: geo_file '%s' size out of range (max %u)",
                          path, GEO_MAX_FILE);
        return -1;
    }
    f = fopen(path, "r");
    if (!f) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: cannot open geo_file '%s'", path);
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        if (parse_rule_text(line, c, path, lineno, err)) {
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return 0;
}

static int parse_block(const char *text, size_t len, struct mf_site_cfg *c,
                       mf_error *err) {
    ModCfg it;
    char line[1024];
    int lineno = 0;
    if (!text || !len) return 0;
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[6];
        int n, i;
        lineno++;
        {
            char *hash = strchr(line, '#');
            if (hash) *hash = 0;
        }
        n = modcfg_split(line, a, 6);
        if (n < 1) continue;
        if (!strcmp(a[0], "geo_file")) {
            if (n != 2) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "geoip: geo_file requires one path");
                return -1;
            }
            if (load_file(a[1], c, err)) return -1;
        } else if (!strcmp(a[0], "cidr")) {
            if (n != 3) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "geoip: cidr requires '<cidr> <label>'");
                return -1;
            }
            if (add_rule(c, a[1], a[2], err)) return -1;
        } else if (!strcmp(a[0], "deny_label")) {
            if (n != 2 || check_label(a[1], err)) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "geoip: deny_label requires one label");
                return -1;
            }
            if (c->ndeny >= GEO_MAX_DENY) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "geoip: too many deny_label entries (max %u)",
                                  GEO_MAX_DENY);
                return -1;
            }
            for (i = 0; i < (int)c->ndeny; i++)
                if (!strcasecmp(c->deny[i], a[1])) break;
            if (i == (int)c->ndeny)
                snprintf(c->deny[c->ndeny++], sizeof(c->deny[0]), "%s", a[1]);
        } else if (!strcmp(a[0], "deny_default")) {
            if (n != 2 || (strcmp(a[1], "0") && strcmp(a[1], "1"))) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "geoip: deny_default requires 0|1");
                return -1;
            }
            c->deny_default = a[1][0] == '1';
        } else if (!strcmp(a[0], "default_label")) {
            if (n != 2 || check_label(a[1], err)) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "geoip: default_label requires one label");
                return -1;
            }
            snprintf(c->default_label, sizeof(c->default_label), "%s", a[1]);
        } else if (!strcmp(a[0], "header_name")) {
            size_t k;
            if (n != 2 || strlen(a[1]) >= sizeof(c->header)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "geoip: header_name requires one name");
                return -1;
            }
            for (k = 0; a[1][k]; k++) {
                unsigned char ch = (unsigned char)a[1][k];
                if (!(isalnum(ch) || ch == '-' || ch == '_')) {
                    if (err) snprintf(err->message, sizeof(err->message),
                                      "geoip: invalid header_name '%s'", a[1]);
                    return -1;
                }
            }
            snprintf(c->header, sizeof(c->header), "%s", a[1]);
        } else {
            if (err) snprintf(err->message, sizeof(err->message),
                              "geoip: unknown directive '%s' (line %d)",
                              a[0], lineno);
            return -1;
        }
    }
    return 0;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c;
    mf_error e;
    memset(&e, 0, sizeof(e));
    (void)m; (void)site;
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    snprintf(c->header, sizeof(c->header), "X-Geo-Label");
    if (g && gl && parse_block(g, gl, c, &e)) goto fail;
    if (s && sl && parse_block(s, sl, c, &e)) goto fail;
    if (!c->nrules && !c->default_label[0] && !c->deny_default) {
        if (!e.message[0])
            snprintf(e.message, sizeof(e.message),
                     "geoip: no geo_file/cidr/default_label/deny_default configured");
        goto fail;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
fail:
    free(c->rules);
    free(c);
    if (err && e.message[0]) *err = e;
    return MF_STATUS_ERR;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfgp) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    (void)m;
    if (!c) return;
    free(c->rules);
    free(c);
}

static int prefix_match(const unsigned char *a, const unsigned char *b,
                        int prefix) {
    int bytes = prefix / 8;
    int rem = prefix % 8;
    if (bytes && memcmp(a, b, (size_t)bytes) != 0) return 0;
    if (rem) {
        unsigned char mask = (unsigned char)(0xff << (8 - rem));
        if ((a[bytes] & mask) != (b[bytes] & mask)) return 0;
    }
    return 1;
}

static const GeoRule *find_longest(const struct mf_site_cfg *c,
                                   const char *ip) {
    char buf[128], *p, *zone;
    int family;
    unsigned char addr[16];
    const GeoRule *best = NULL;
    size_t i;
    if (!c || !ip || strlen(ip) >= sizeof(buf)) return NULL;
    snprintf(buf, sizeof(buf), "%s", ip);
    if (buf[0] == '[') {
        p = strchr(buf, ']');
        if (!p) return NULL;
        *p = 0;
        memmove(buf, buf + 1, strlen(buf));
    }
    zone = strchr(buf, '%');
    if (zone) *zone = 0;
    if (inet_pton(AF_INET, buf, addr) == 1) {
        family = AF_INET;
    } else if (inet_pton(AF_INET6, buf, addr) == 1) {
        family = AF_INET6;
    } else {
        /* tolerate IPv4:port */
        p = strchr(buf, ':');
        if (!p) return NULL;
        *p = 0;
        if (inet_pton(AF_INET, buf, addr) != 1) return NULL;
        family = AF_INET;
    }
    for (i = 0; i < c->nrules; i++) {
        const GeoRule *r = &c->rules[i];
        if (r->family != family) continue;
        if (!prefix_match(r->addr, addr, r->prefix)) continue;
        if (!best || r->prefix > best->prefix) best = r;
    }
    return best;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *ip, *label;
    const GeoRule *rule;
    unsigned i;
    if (!ctx || !ctx->host || !c || !req) return MF_FLOW_CONTINUE;
    ip = ctx->host->req_client_ip ? ctx->host->req_client_ip(req) : NULL;
    if (!ip || !*ip) return MF_FLOW_CONTINUE;
    rule = find_longest(c, ip);
    label = rule ? rule->label : c->default_label;
    if (!rule && c->deny_default) {
        if (ctx->host->log)
            ctx->host->log(MF_LOGLEVEL_WARN,
                           "geoip: unmatched client denied by deny_default");
        if (ctx->host->req_respond)
            ctx->host->req_respond(req, 403, "text/plain; charset=utf-8",
                                   "geo denied\n", 11);
        return MF_FLOW_DENY;
    }
    if (!label[0]) return MF_FLOW_CONTINUE;
    for (i = 0; i < c->ndeny; i++) {
        if (!strcasecmp(c->deny[i], label)) {
            if (ctx->host->log)
                ctx->host->log(MF_LOGLEVEL_WARN,
                               "geoip: request denied by CIDR policy");
            if (ctx->host->req_respond)
                ctx->host->req_respond(req, 403, "text/plain; charset=utf-8",
                                       "geo denied\n", 11);
            return MF_FLOW_DENY;
        }
    }
    if (label[0] && ctx->host->req_header_set &&
        ctx->host->req_header_set(req, c->header, label) == 0)
        return MF_FLOW_MODIFIED;
    return MF_FLOW_CONTINUE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *ctx;
    mf_filter_ops ops;
    if (!host || !host->req_client_ip || !host->req_header_set ||
        !host->req_respond) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "geoip: host API missing request helpers");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "geoip";
    ops.phases = MF_FILTER_PHASE_REQUEST;
    ops.priority = 12;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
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
    .id = "org.minnow.geoip",
    .name = "geoip",
    .version = "1.0.0",
    .description = "static CIDR/geo-label access policy (IPv4/IPv6 longest-prefix)",
    .license = "MIT",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = NULL
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
