/* LDAP / Active Directory authentication module (HTTP Basic credentials
 * verified against LDAP: service bind -> search -> user bind -> groups).
 * Uses libldap via dlopen (no core link dependency). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include "../common/modcfg.h"

typedef struct ldap LDAP;
typedef struct ldapmsg LDAPMessage;
typedef struct { unsigned long bv_len; char *bv_val; } BerValue;
typedef struct ldapcontrol LDAPControl;

typedef int (*fn_initialize)(LDAP **, const char *);
typedef int (*fn_set_option)(LDAP *, int, const void *);
typedef int (*fn_simple_bind_s)(LDAP *, const char *, const char *);
typedef int (*fn_search_ext_s)(LDAP *, const char *, int, const char *, char **,
                               int, LDAPControl **, LDAPControl **,
                               struct timeval *, int, LDAPMessage **);
typedef LDAPMessage *(*fn_first_entry)(LDAP *, LDAPMessage *);
typedef char *(*fn_get_dn)(LDAP *, LDAPMessage *);
typedef void (*fn_memfree)(void *);
typedef BerValue **(*fn_get_values_len)(LDAP *, LDAPMessage *, const char *);
typedef void (*fn_value_free_len)(BerValue **);
typedef void (*fn_msgfree)(LDAPMessage *);
typedef int (*fn_unbind)(LDAP *, LDAPControl **, LDAPControl **);
typedef char *(*fn_err2string)(int);
typedef int (*fn_start_tls)(LDAP *, LDAPControl **, LDAPControl **);

#define LDAP_OPT_PROTOCOL_VERSION 0x11
#define LDAP_OPT_NETWORK_TIMEOUT 0x5005
#define LDAP_OPT_REFERRALS 0x8

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    void *dl;
    fn_initialize initialize; fn_set_option set_option;
    fn_simple_bind_s simple_bind_s; fn_search_ext_s search_ext_s;
    fn_first_entry first_entry; fn_get_dn get_dn; fn_memfree memfree;
    fn_get_values_len get_values_len; fn_value_free_len value_free_len;
    fn_msgfree msgfree; fn_unbind unbind; fn_err2string err2string;
    fn_start_tls start_tls;
} Ldap;

#define MAX_HMAP 6
struct mf_site_cfg {
    char uri[512], base[512], bind_dn[256], bind_pw[256];
    char filter[256], req_group[256], header[64];
    int starttls, timeout_ms;
    char allow_path[8][192]; int nallow;
    char hmap_key[2][MAX_HMAP][64], hmap_hdr[2][MAX_HMAP][64]; int nhmap;
};

static int load_ldap(Ldap *l, mf_error *err) {
    static const char *const names[] = { "libldap.so.2", "libldap-2.5.so.0", "libldap.so", NULL };
    int i;
    if (l->dl) return 0;
    for (i = 0; names[i]; i++) {
        l->dl = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
        if (l->dl) break;
    }
    if (!l->dl) { if (err) snprintf(err->message, sizeof(err->message), "ldap: cannot load libldap"); return -1; }
#define LD(name) do { *(void **)(&l->name) = dlsym(l->dl, "ldap_" #name); \
    if (!l->name) { snprintf(err->message, sizeof(err->message), "ldap: missing ldap_" #name); return -1; } } while (0)
    LD(initialize); LD(set_option); LD(simple_bind_s); LD(search_ext_s);
    LD(first_entry); LD(get_dn); LD(memfree); LD(get_values_len);
    LD(value_free_len); LD(msgfree); LD(unbind); LD(err2string);
    *(void **)(&l->start_tls) = dlsym(l->dl, "ldap_start_tls_s");
#undef LD
    return 0;
}

static void parse(const char *t, size_t len, struct mf_site_cfg *c, mf_error *err) {
    ModCfg it; char line[1024];
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[5]; int n = modcfg_split(line, a, 5);
        if (n < 1) continue;
        if (!strcmp(a[0], "uri") && n >= 2) snprintf(c->uri, sizeof(c->uri), "%s", a[1]);
        else if (!strcmp(a[0], "base") && n >= 2) snprintf(c->base, sizeof(c->base), "%s", a[1]);
        else if (!strcmp(a[0], "bind_dn") && n >= 2) snprintf(c->bind_dn, sizeof(c->bind_dn), "%s", a[1]);
        else if (!strcmp(a[0], "bind_password") && n >= 2) snprintf(c->bind_pw, sizeof(c->bind_pw), "%s", a[1]);
        else if (!strcmp(a[0], "search_filter") && n >= 2) snprintf(c->filter, sizeof(c->filter), "%s", a[1]);
        else if (!strcmp(a[0], "required_group") && n >= 2) snprintf(c->req_group, sizeof(c->req_group), "%s", a[1]);
        else if (!strcmp(a[0], "header") && n >= 2) snprintf(c->header, sizeof(c->header), "%s", a[1]);
        else if (!strcmp(a[0], "starttls") && n >= 2) c->starttls = atoi(a[1]);
        else if (!strcmp(a[0], "timeout_ms") && n >= 2) c->timeout_ms = atoi(a[1]);
        else if (!strcmp(a[0], "allow_path") && n >= 2 && c->nallow < 8)
            snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
        else if (!strcmp(a[0], "header_map") && n >= 3 && c->nhmap < MAX_HMAP) {
            snprintf(c->hmap_key[0][c->nhmap], 64, "%s", a[1]);
            snprintf(c->hmap_hdr[0][c->nhmap], 64, "%s", a[2]);
            c->nhmap++;
        } else if (err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message), "ldap: unknown directive %s", a[0]);
        }
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c; mf_error e;
    (void)m; (void)site;
    memset(&e, 0, sizeof(e));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    snprintf(c->filter, sizeof(c->filter), "(uid=%%s)");
    snprintf(c->header, sizeof(c->header), "X-Auth-User");
    c->timeout_ms = 3000;
    if (g && gl) parse(g, gl, c, &e);
    if (s && sl) parse(s, sl, c, &e);
    if (e.message[0]) { if (err) *err = e; free(c); return MF_STATUS_ERR; }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *c) { (void)m; free(c); }

static void filter_escape(const char *in, char *out, size_t cap) {
    size_t o = 0;
    while (*in && o + 4 < cap) {
        unsigned char ch = (unsigned char)*in++;
        if (ch == '*' || ch == '(' || ch == ')' || ch == '\\' || ch == '\0') {
            o += (size_t)snprintf(out + o, cap - o, "\\%02x", ch);
        } else out[o++] = (char)ch;
    }
    out[o] = 0;
}

static int entry_attr(Ldap *l, LDAP *ld, LDAPMessage *ent, const char *name,
                      char *out, size_t cap, int want_list, char list[][192], int *nlist) {
    BerValue **vals = l->get_values_len(ld, ent, name);
    int found = 0;
    if (!vals) return 0;
    if (want_list) {
        int i;
        for (i = 0; vals[i] && *nlist < 8; i++) {
            size_t n = vals[i]->bv_len < 191 ? vals[i]->bv_len : 191;
            memcpy(list[*nlist], vals[i]->bv_val, n);
            list[*nlist][n] = 0;
            (*nlist)++;
        }
        found = *nlist > 0;
    } else if (vals[0]) {
        size_t n = vals[0]->bv_len < cap - 1 ? vals[0]->bv_len : cap - 1;
        memcpy(out, vals[0]->bv_val, n); out[n] = 0;
        found = 1;
    }
    l->value_free_len(vals);
    return found;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ldap *l = (Ldap *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path, *auth;
    size_t vlen = 0;
    char dec[512], user[128], pass[256], filt[512], esc[256];
    char user_dn[512] = "", uid[128] = "", mail[128] = "", groups[8][192];
    int ngroups = 0, i, auth_ok = 0, group_ok = 1, rc;
    LDAP *ld = NULL;
    LDAPMessage *res = NULL;
    char *attrs[] = { "uid", "mail", "memberOf", "cn", NULL };
    struct timeval tv;
    mf_error err;
    if (!c) return MF_FLOW_CONTINUE;
    if (!c->uri[0] || !c->base[0]) return MF_FLOW_CONTINUE;
    path = l->host->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return MF_FLOW_CONTINUE;
    auth = l->host->req_header_get(req, "Authorization", &vlen);
    if (auth && vlen > 6 && !strncasecmp(auth, "Basic ", 6)) {
        long n = l->host->b64url_decode(auth + 6, vlen - 6, (unsigned char *)dec, sizeof(dec) - 1);
        if (n > 0) {
            char *colon;
            dec[n] = 0;
            colon = memchr(dec, ':', (size_t)n);
            if (colon) {
                size_t ul = (size_t)(colon - dec);
                if (ul < sizeof(user)) {
                    memcpy(user, dec, ul); user[ul] = 0;
                    snprintf(pass, sizeof(pass), "%s", colon + 1);
                    pthread_mutex_lock(&l->lock);
                    memset(&err, 0, sizeof(err));
                    if (load_ldap(l, &err) != 0) {
                        l->host->log(MF_LOGLEVEL_ERROR, err.message[0] ? err.message : "ldap: load failed");
                    } else if (l->initialize(&ld, c->uri) != 0) {
                        l->host->log(MF_LOGLEVEL_ERROR, "ldap: initialize failed");
                    } else {
                        int opt = 3;
                        struct timeval ntv;
                        ntv.tv_sec = c->timeout_ms / 1000;
                        ntv.tv_usec = (c->timeout_ms % 1000) * 1000;
                        l->set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &opt);
                        l->set_option(ld, LDAP_OPT_NETWORK_TIMEOUT, &ntv);
                        if (c->starttls && l->start_tls) l->start_tls(ld, NULL, NULL);
                        if (c->bind_dn[0]) rc = l->simple_bind_s(ld, c->bind_dn, c->bind_pw);
                        else rc = 0;
                        if (rc != 0) l->host->log(MF_LOGLEVEL_WARN, "ldap: service bind failed");
                        if (rc == 0) {
                            filter_escape(user, esc, sizeof(esc));
                            {
                                const char *pct = strstr(c->filter, "%s");
                                if (pct) {
                                    size_t pre = (size_t)(pct - c->filter);
                                    snprintf(filt, sizeof(filt), "%.*s%s%s", (int)pre, c->filter, esc, pct + 2);
                                } else snprintf(filt, sizeof(filt), "%s", c->filter);
                            }
                            tv.tv_sec = c->timeout_ms / 1000;
                            tv.tv_usec = (c->timeout_ms % 1000) * 1000;
                            rc = l->search_ext_s(ld, c->base, 2 /* subtree */, filt, attrs, 0,
                                                 NULL, NULL, &tv, 1, &res);
                            if (rc != 0) l->host->log(MF_LOGLEVEL_WARN, "ldap: search failed");
                            if (rc == 0 && res) {
                                LDAPMessage *ent = l->first_entry(ld, res);
                                if (ent) {
                                    char *dn = l->get_dn(ld, ent);
                                    if (dn) { snprintf(user_dn, sizeof(user_dn), "%s", dn); l->memfree(dn); }
                                    entry_attr(l, ld, ent, "uid", uid, sizeof(uid), 0, NULL, NULL);
                                    entry_attr(l, ld, ent, "mail", mail, sizeof(mail), 0, NULL, NULL);
                                    entry_attr(l, ld, ent, "memberOf", NULL, 0, 1, groups, &ngroups);
                                }
                                l->msgfree(res); res = NULL;
                            }
                            if (user_dn[0] && pass[0]) {
                                rc = l->simple_bind_s(ld, user_dn, pass);
                                if (rc == 0) auth_ok = 1;
                                else l->host->log(MF_LOGLEVEL_WARN, "ldap: user bind failed");
                            } else l->host->log(MF_LOGLEVEL_WARN, "ldap: user entry/password missing");
                        }
                        l->unbind(ld, NULL, NULL);
                    }
                    if (err.message[0]) l->host->log(MF_LOGLEVEL_ERROR, err.message);
                    pthread_mutex_unlock(&l->lock);
                }
            }
        }
    }
    if (auth_ok && c->req_group[0]) {
        group_ok = 0;
        for (i = 0; i < ngroups; i++)
            if (!strcmp(groups[i], c->req_group) || strstr(groups[i], c->req_group)) group_ok = 1;
    }
    if (!auth_ok || !group_ok) {
        char chal[192];
        snprintf(chal, sizeof(chal), "Basic realm=\"%s\"", "Arremon LDAP");
        l->host->req_response_header(req, "WWW-Authenticate", chal);
        l->host->req_respond(req, 401, "text/plain; charset=utf-8", "Unauthorized\n", 13);
        return MF_FLOW_DENY;
    }
    if (!uid[0]) snprintf(uid, sizeof(uid), "%s", user);
    l->host->req_header_set(req, c->header, uid);
    for (i = 0; i < c->nhmap; i++) {
        if (!strcmp(c->hmap_key[0][i], "mail") && mail[0])
            l->host->req_header_set(req, c->hmap_hdr[0][i], mail);
        else if (!strcmp(c->hmap_key[0][i], "uid"))
            l->host->req_header_set(req, c->hmap_hdr[0][i], uid);
    }
    return MF_FLOW_MODIFIED;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Ldap *l = calloc(1, sizeof(*l));
    mf_filter_ops ops;
    if (!l) return MF_STATUS_ERR;
    l->host = host;
    pthread_mutex_init(&l->lock, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "ldap";
    ops.phases = MF_FILTER_PHASE_AUTHN; ops.priority = 32;
    ops.on_authn = on_request;
    ops.compile = compile_cfg; ops.free_site_cfg = free_cfg; ops.on_request = on_request;
    if (host->register_filter((mf_module *)l, &ops, err) != MF_STATUS_OK) { free(l); return MF_STATUS_ERR; }
    *out = (mf_module *)l;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) {
    Ldap *l = (Ldap *)m;
    if (!l) return;
    if (l->dl) dlclose(l->dl);
    pthread_mutex_destroy(&l->lock);
    free(l);
}
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.auth_ldap", .name = "auth_ldap", .version = "1.0.0",
    .description = "LDAP/Active Directory HTTP Basic authentication",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
