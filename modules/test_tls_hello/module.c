/* Fixture module for the TLS_HELLO phase:
 *   sni_map <hostname> <site_index>   (repeatable, up to 8)
 *   alpn_select <protocol>
 * Maps an SNI name to another loaded site and/or forces an ALPN protocol the
 * client offered (ALPN override is honored by the OpenSSL backend). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_MAP 8
struct mf_site_cfg {
    char map_sni[MAX_MAP][128];
    int map_site[MAX_MAP];
    int nmap;
    char alpn[64];
};

typedef struct { const mf_host_api *host; } ModCtx;

static void trim(char *s) {
    size_t n = strlen(s), i;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    for (i = 0; s[i] == ' ' || s[i] == '\t'; i++) {}
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int parse_cfg(const char *g, size_t gl, const char *site, size_t sl,
                     struct mf_site_cfg *c, mf_error *err) {
    const char *parts[2] = {g, site};
    size_t lens[2] = {gl, sl};
    int pi;
    memset(c, 0, sizeof(*c));
    for (pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        size_t left = lens[pi];
        while (p && left) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            char line[512], kw[64], a[128], b[64];
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll);
            line[ll] = 0;
            trim(line);
            if (line[0] && line[0] != '#') {
                a[0] = b[0] = 0;
                if (sscanf(line, "%63s %127s %63s", kw, a, b) >= 2) {
                    if (!strcmp(kw, "sni_map") && b[0] && c->nmap < MAX_MAP) {
                        char *ep = NULL;
                        long idx = strtol(b, &ep, 10);
                        if (!ep || *ep) {
                            if (err && !err->message[0])
                                snprintf(err->message, sizeof(err->message),
                                         "test_tls_hello: bad site index");
                        } else {
                            snprintf(c->map_sni[c->nmap], 128, "%s", a);
                            c->map_site[c->nmap] = (int)idx;
                            c->nmap++;
                        }
                    } else if (!strcmp(kw, "alpn_select")) {
                        snprintf(c->alpn, sizeof(c->alpn), "%s", a);
                    } else if (err && !err->message[0]) {
                        snprintf(err->message, sizeof(err->message),
                                 "test_tls_hello: unknown directive %s", kw);
                    }
                }
            }
            if (!nl) break;
            left -= (size_t)(nl - p) + 1;
            p = nl + 1;
        }
    }
    if (err && err->message[0]) return MF_STATUS_ERR;
    return MF_STATUS_OK;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m; (void)site;
    if (!c) return MF_STATUS_ERR;
    if (parse_cfg(g, gl, s, sl, c, err) != MF_STATUS_OK) {
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static mf_flow on_tls_hello(mf_module *m, mf_site_cfg *cfgp,
                            mf_tls_hello *hello) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i, changed = 0;
    (void)m;
    if (!c || !hello) return MF_FLOW_CONTINUE;
    for (i = 0; i < c->nmap; i++) {
        if (!strcasecmp(hello->sni, c->map_sni[i])) {
            if (hello->site_index != c->map_site[i]) {
                hello->site_index = c->map_site[i];
                changed = 1;
            }
            break;
        }
    }
    if (c->alpn[0]) {
        snprintf(hello->selected_alpn, sizeof(hello->selected_alpn), "%s",
                 c->alpn);
        changed = 1;
    }
    return changed ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    ModCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "tls_hello";
    ops.phases = MF_FILTER_PHASE_TLS_HELLO;
    ops.priority = 10;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_tls_hello = on_tls_hello;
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
    .id = "org.arremon.test.tlshello", .name = "test_tls_hello",
    .version = "1.0.0", .description = "test TLS_HELLO phase fixture",
    .license = "MIT", .flags = 0, .init = mod_init, .shutdown = mod_shutdown,
    .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
