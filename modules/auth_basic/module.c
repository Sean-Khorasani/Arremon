/* HTTP Basic authentication module (static users or SHA-256 hashes). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "../common/modcfg.h"

#define MAX_USERS 32
typedef struct { char name[64]; int is_hash; char secret[128]; } BasicUser;
struct mf_site_cfg {
    char realm[128];
    char header[64];
    char allow_path[16][192];
    int nallow;
    BasicUser users[MAX_USERS];
    int nusers;
};
typedef struct { const mf_host_api *host; } Ctx;

static int ct_eq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b), i;
    unsigned char d = (unsigned char)(la ^ lb);
    for (i = 0; i < la || i < lb; i++) {
        unsigned char ca = i < la ? (unsigned char)a[i] : 0;
        unsigned char cb = i < lb ? (unsigned char)b[i] : 0;
        d |= (unsigned char)(ca ^ cb);
    }
    return d == 0;
}

static int hexenc(const unsigned char *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[i*2] = hx[in[i] >> 4]; out[i*2+1] = hx[in[i] & 15]; }
    out[n*2] = 0;
    return 0;
}

static void parse(const char *t, size_t len, struct mf_site_cfg *c, mf_error *err) {
    ModCfg it; char line[1024];
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[5]; int n = modcfg_split(line, a, 5);
        if (n < 1) continue;
        if (!strcmp(a[0], "realm") && n >= 2) snprintf(c->realm, sizeof(c->realm), "%s", a[1]);
        else if (!strcmp(a[0], "header") && n >= 2) snprintf(c->header, sizeof(c->header), "%s", a[1]);
        else if (!strcmp(a[0], "allow_path") && n >= 2 && c->nallow < 16)
            snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
        else if (!strcmp(a[0], "user") && n >= 3) {
            if (c->nusers < MAX_USERS) {
                BasicUser *u = &c->users[c->nusers++];
                u->is_hash = 0;
                snprintf(u->name, sizeof(u->name), "%s", a[1]);
                snprintf(u->secret, sizeof(u->secret), "%s", a[2]);
            }
        } else if (!strcmp(a[0], "user_sha256") && n >= 3) {
            if (c->nusers < MAX_USERS) {
                BasicUser *u = &c->users[c->nusers++];
                u->is_hash = 1;
                snprintf(u->name, sizeof(u->name), "%s", a[1]);
                snprintf(u->secret, sizeof(u->secret), "%s", a[2]);
            }
        } else if (err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message), "auth_basic: unknown directive %s", a[0]);
        }
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c;
    mf_error e; (void)m; (void)site;
    memset(&e, 0, sizeof(e));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    snprintf(c->realm, sizeof(c->realm), "Restricted");
    snprintf(c->header, sizeof(c->header), "X-Auth-User");
    if (g && gl) parse(g, gl, c, &e);
    if (s && sl) parse(s, sl, c, &e);
    if (e.message[0]) { if (err) *err = e; free(c); return MF_STATUS_ERR; }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *c) { (void)m; free(c); }

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path, *auth, *value;
    size_t vlen = 0;
    unsigned char dec[512];
    char user[128], pass[256];
    long n;
    int i, ok = 0;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return MF_FLOW_CONTINUE;
    auth = ctx->host->req_header_get(req, "Authorization", &vlen);
    if (auth && vlen > 6 && !strncasecmp(auth, "Basic ", 6)) {
        n = ctx->host->b64url_decode(auth + 6, vlen - 6, dec, sizeof(dec) - 1);
        if (n > 0) {
            char *colon;
            dec[n] = 0;
            colon = memchr(dec, ':', (size_t)n);
            if (colon) {
                size_t ul = (size_t)(colon - (char *)dec);
                if (ul < sizeof(user)) {
                    memcpy(user, dec, ul); user[ul] = 0;
                    snprintf(pass, sizeof(pass), "%s", colon + 1);
                    for (i = 0; i < c->nusers && !ok; i++) {
                        if (strcmp(c->users[i].name, user) != 0) continue;
                        if (c->users[i].is_hash) {
                            unsigned char dg[32]; char hx[65];
                            ctx->host->sha256(pass, strlen(pass), dg);
                            hexenc(dg, 32, hx);
                            if (ct_eq(hx, c->users[i].secret)) ok = 1;
                        } else if (ct_eq(pass, c->users[i].secret)) ok = 1;
                    }
                }
            }
        }
    }
    if (!ok) {
        char wa[192];
        snprintf(wa, sizeof(wa), "Basic realm=\"%s\"", c->realm);
        ctx->host->req_response_header(req, "WWW-Authenticate", wa);
        ctx->host->req_respond(req, 401, "text/plain; charset=utf-8",
                               "Authentication required\n", 24);
        return MF_FLOW_DENY;
    }
    value = user;
    ctx->host->req_header_set(req, c->header, value);
    return MF_FLOW_MODIFIED;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Ctx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "basic";
    ops.phases = MF_FILTER_PHASE_AUTHN; ops.priority = 30;
    ops.on_authn = on_request;
    ops.compile = compile_cfg; ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) { free(ctx); return MF_STATUS_ERR; }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.auth_basic", .name = "auth_basic", .version = "1.0.0",
    .description = "HTTP Basic authentication", .license = "MIT", .init = mod_init,
    .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
